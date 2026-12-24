package agent

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"obsidra/db"
)

func TestOpenHuntProofIssueRules(t *testing.T) {
	full := &db.Coverage{Denominator: 10, Tested: 10}
	partial := &db.Coverage{Denominator: 10, Tested: 6}
	if got := openHuntProofIssue(DefaultHuntGoal, "", full, false, false, 0); !strings.Contains(got, "open-ended") {
		t.Fatalf("single-finding proof of the default goal must be refused, got %q", got)
	}
	if got := openHuntProofIssue(DefaultHuntGoal, "", full, false, true, 2); !strings.Contains(got, "intent") {
		t.Fatalf("exhausted proof with active intents must be refused, got %q", got)
	}
	if got := openHuntProofIssue(DefaultHuntGoal, "", partial, false, true, 0); !strings.Contains(got, "coverage") {
		t.Fatalf("exhausted proof with partial coverage must be refused, got %q", got)
	}
	if got := openHuntProofIssue(DefaultHuntGoal, "", partial, true, true, 0); got != "" {
		t.Fatalf("coverage-disabled exhausted proof must be accepted, got %q", got)
	}
	if got := openHuntProofIssue(DefaultHuntGoal, "", full, false, true, 0); got != "" {
		t.Fatalf("exhausted proof after drain and coverage must be accepted, got %q", got)
	}
	if got := openHuntProofIssue("Find IDOR in acme.test", "", full, false, false, 0); got != "" {
		t.Fatalf("finite goal must not be treated as an open-ended hunt, got %q", got)
	}
	if got := openHuntProofIssue("Find as many RCE vulnerabilities as possible", "", full, false, false, 0); !strings.Contains(got, "open-ended") {
		t.Fatalf("open-ended phrasing must require exhaustion, got %q", got)
	}
	// Legacy goals (no structured goal_mode) still infer from wording, but the
	// inference must see exhaustive phrasing beyond the literal "as many ...
	// as possible" pair and must not invert on a prohibition.
	if got := openHuntProofIssue("Find all exploitable vulnerabilities across acme.test", "", full, false, false, 0); !strings.Contains(got, "open-ended") {
		t.Fatalf("exhaustive 'find all' wording must require exhaustion, got %q", got)
	}
	if got := openHuntProofIssue("Do not hunt for as many issues as possible; verify the IDOR on acme.test", "", full, false, false, 0); got != "" {
		t.Fatalf("negated 'as many ... as possible' must not gate a finite goal, got %q", got)
	}
}

// TestSetGoalsPersistsGoalMode: goal_mode is a structured goal field with values
// open_ended / finite. set_goals must persist the canonical value, drop any
// finite intent cap on open_ended goals, normalize aliases, and reject unknown
// values instead of silently storing an unprovable goal.
func TestGoalSetGoalsPersistsGoalMode(t *testing.T) {
	d := testDB(t)
	t.Cleanup(func() { _ = d.Close() })
	task, err := d.CreateTask("goal mode persistence", "https://acme.test", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM tasks WHERE id=$1`, task.ID) })
	store := d.Exploration(task.ExplorationID)
	ts := NewToolSet(store, "planner")
	ts.SetTaskID(task.ID)
	tool := ts.setGoals()

	call := func(payload any) (string, bool) {
		t.Helper()
		in, _ := json.Marshal(payload)
		res, err := tool.Call(context.Background(), in, nil)
		if err != nil {
			t.Fatalf("set_goals call: %v", err)
		}
		return res.Flatten(), res.IsError
	}
	goalPayloads := func() map[string]map[string]any {
		t.Helper()
		nodes, err := store.ListByKind(db.KindGoal, 20)
		if err != nil {
			t.Fatal(err)
		}
		out := map[string]map[string]any{}
		for _, n := range nodes {
			var p map[string]any
			if err := json.Unmarshal(n.Payload, &p); err != nil {
				t.Fatal(err)
			}
			if text, ok := p["text"].(string); ok {
				out[text] = p
			}
		}
		return out
	}

	if msg, isErr := call(map[string]any{"goals": []map[string]any{
		{"text": "Confirm the SSRF in acme.test", "success_criteria": "a verified SSRF finding with recorded traffic", "goal_mode": "open_ended", "budget_max_intents": 12},
		{"text": "Prove IDOR in acme.test", "success_criteria": "a verified IDOR finding with recorded traffic", "goal_mode": "finite", "budget_max_intents": 7},
	}}); isErr {
		t.Fatalf("set_goals batch refused: %s", msg)
	}
	payloads := goalPayloads()
	open := payloads["Confirm the SSRF in acme.test"]
	if open == nil || open["goal_mode"] != "open_ended" {
		t.Fatalf("open_ended goal_mode was not persisted: %v", open)
	}
	if v, ok := open["budget_max_intents"]; ok && v != nil {
		t.Fatalf("open_ended goal must not carry a finite intent cap, got %v", v)
	}
	finite := payloads["Prove IDOR in acme.test"]
	if finite == nil || finite["goal_mode"] != "finite" {
		t.Fatalf("finite goal_mode was not persisted: %v", finite)
	}
	if finite["budget_max_intents"] == nil {
		t.Fatalf("finite goal lost its budget cap: %v", finite)
	}

	// Reasonable aliases normalize to the canonical payload value.
	if msg, isErr := call(map[string]any{
		"text": "Normalize my goal mode", "success_criteria": "a verified finding on acme.test", "goal_mode": "open-ended",
	}); isErr {
		t.Fatalf("open-ended alias refused: %s", msg)
	}
	if got := goalPayloads()["Normalize my goal mode"]; got == nil || got["goal_mode"] != "open_ended" {
		t.Fatalf("open-ended alias was not normalized to open_ended: %v", got)
	}

	// An unrecognized explicit mode must be rejected, not silently ignored.
	if msg, isErr := call(map[string]any{
		"text": "Bad mode goal", "success_criteria": "a verified finding on acme.test", "goal_mode": "sometimes",
	}); !isErr || !strings.Contains(msg, "goal_mode") {
		t.Fatalf("invalid goal_mode must be rejected with a goal_mode error, got isErr=%v: %s", isErr, msg)
	}
	if got := goalPayloads()["Bad mode goal"]; got != nil {
		t.Fatalf("goal with invalid goal_mode was stored: %v", got)
	}
}

// TestProveGoalHonorsStructuredGoalMode: prove_goal must honor the explicit
// goal_mode over wording in both directions — an open_ended goal with finite
// text still needs exhaustion, and a finite goal with "as many ... as possible"
// text is proven by one confirmed finding/fact.
func TestProveGoalHonorsStructuredGoalMode(t *testing.T) {
	d := testDB(t)
	t.Cleanup(func() { _ = d.Close() })
	task, err := d.CreateTask("structured goal mode proof", "https://acme.test", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM tasks WHERE id=$1`, task.ID) })
	store := d.Exploration(task.ExplorationID)
	factID, err := store.AddNode(db.KindFact, map[string]any{
		"summary": "SSRF confirmed on acme.test with a recorded request and response.",
	}, 0, "confirmed", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	ts := NewToolSet(store, "planner")
	ts.SetTaskID(task.ID)
	ts.as = d.Assets()
	prove := ts.proveGoal()
	call := func(payload map[string]any) (string, bool) {
		t.Helper()
		in, _ := json.Marshal(payload)
		res, err := prove.Call(context.Background(), in, nil)
		if err != nil {
			t.Fatal(err)
		}
		return res.Flatten(), res.IsError
	}

	t.Run("open_ended goal with finite wording requires exhaustion", func(t *testing.T) {
		goalID, err := store.AddNode(db.KindGoal, map[string]any{
			"text": "Confirm the SSRF in acme.test", "goal_mode": "open_ended",
		}, 0, "open", "system", nil)
		if err != nil {
			t.Fatal(err)
		}
		msg, isErr := call(map[string]any{
			"goal_id": goalID, "evidence_id": factID, "reason": "confirmed the SSRF with recorded evidence",
		})
		if !isErr || !strings.Contains(msg, "open-ended") {
			t.Fatalf("structured open_ended goal must refuse a single-proof claim, got isErr=%v: %s", isErr, msg)
		}
		if g, _ := store.GetNode(goalID); g == nil || g.State == "met" {
			t.Fatalf("open_ended goal was marked met by a single fact: %+v", g)
		}

		intentID, err := store.AddNode(db.KindIntent, map[string]any{"summary": "keep testing"}, 0, "open", "planner", nil)
		if err != nil {
			t.Fatal(err)
		}
		msg, isErr = call(map[string]any{
			"goal_id": goalID, "evidence_id": factID, "reason": "hunt exhausted", "exhausted": true,
		})
		if !isErr || !strings.Contains(msg, "intent") {
			t.Fatalf("exhausted open_ended goal must wait for active intents, got isErr=%v: %s", isErr, msg)
		}
		if err := store.SetNodeState(intentID, "done"); err != nil {
			t.Fatal(err)
		}
		msg, isErr = call(map[string]any{
			"goal_id": goalID, "evidence_id": factID, "reason": "all directions drained", "exhausted": true,
		})
		if isErr {
			t.Fatalf("exhausted structured open_ended goal was refused: %s", msg)
		}
		if g, _ := store.GetNode(goalID); g == nil || g.State != "met" {
			t.Fatalf("exhausted structured open_ended goal not marked met: %+v", g)
		}
	})

	t.Run("finite goal with phrase-y wording proves on one fact", func(t *testing.T) {
		goalID, err := store.AddNode(db.KindGoal, map[string]any{
			"text": "Find as many RCE vulnerabilities as possible", "goal_mode": "finite",
		}, 0, "open", "system", nil)
		if err != nil {
			t.Fatal(err)
		}
		msg, isErr := call(map[string]any{
			"goal_id": goalID, "evidence_id": factID, "reason": "confirmed the SSRF with recorded evidence",
		})
		if isErr {
			t.Fatalf("explicit finite goal was treated as open-ended: %s", msg)
		}
		if g, _ := store.GetNode(goalID); g == nil || g.State != "met" {
			t.Fatalf("finite goal was not marked met: %+v", g)
		}
	})

	t.Run("finite goal cannot be closed by exhaustion", func(t *testing.T) {
		ts.coverageDisabled = true
		goalID, err := store.AddNode(db.KindGoal, map[string]any{
			"text": "Capture all four required proof values", "goal_mode": "finite",
			"success_criteria": "all four values captured and reported",
		}, 0, "open", "system", nil)
		if err != nil {
			t.Fatal(err)
		}
		msg, isErr := call(map[string]any{
			"goal_id": goalID, "evidence_id": factID, "reason": "Exhaustion close at endgame: coverage complete",
			"exhausted": true,
		})
		if !isErr || !strings.Contains(msg, "finite goal cannot be closed by exhaustion") {
			t.Fatalf("finite goal must refuse exhaustion proof, got isErr=%v: %s", isErr, msg)
		}
		if g, _ := store.GetNode(goalID); g == nil || g.State == "met" {
			t.Fatalf("finite goal was marked met by exhaustion: %+v", g)
		}
	})
}

// TestGoalModeInferenceAndNormalization covers the legacy wording fallback and
// the explicit-mode normalization: exhaustive wording beyond the literal
// "as many ... as possible" pair is recognized, prohibitions/negations are not,
// and explicit modes override wording.
func TestGoalModeInferenceAndNormalization(t *testing.T) {
	openCases := []struct {
		name string
		text string
		want bool
	}{
		{"default hunt goal", DefaultHuntGoal, true},
		{"find all exploitable", "Find all exploitable vulnerabilities across acme.test", true},
		{"as many as possible", "Find as many RCE vulnerabilities as possible", true},
		{"as many as you can", "Look for as many issues as you can", true},
		{"exhaustive adverb", "Exhaustively test acme.test and report every finding", true},
		{"entire attack surface", "Hunt the entire attack surface of acme.test", true},
		{"negated as many", "Do not hunt for as many issues as possible; verify the IDOR on acme.test", false},
		{"never find all", "Never look for all vulnerabilities; only confirm the SSRF", false},
		{"not required", "Finding as many issues as possible is not required; verify the SSRF on acme.test", false},
		{"positive request followed by do not stop", "Find as many issues as possible, do not stop early", true},
		{"finite", "Find IDOR in acme.test", false},
	}
	for _, tc := range openCases {
		t.Run(tc.name, func(t *testing.T) {
			if got := InferGoalMode(tc.text, ""); got != GoalModeFinite && got != GoalModeOpenEnded {
				t.Fatalf("InferGoalMode returned non-canonical mode %q", got)
			}
			want := GoalModeFinite
			if tc.want {
				want = GoalModeOpenEnded
			}
			if got := InferGoalMode(tc.text, ""); got != want {
				t.Fatalf("InferGoalMode(%q) = %q, want %q", tc.text, got, want)
			}
			open, ok := goalOpenEndedForMode(tc.text, "", "")
			if !ok || open != tc.want {
				t.Fatalf("goalOpenEndedForMode(%q, legacy) = %v,%v want %v,true", tc.text, open, ok, tc.want)
			}
		})
	}

	for raw, want := range map[string]string{
		"open_ended": GoalModeOpenEnded, "open-ended": GoalModeOpenEnded, " Open Ended ": GoalModeOpenEnded,
		"exhaustive": GoalModeOpenEnded, "finite": GoalModeFinite, " BOUNDED ": GoalModeFinite,
		"": "", "sometimes": "",
	} {
		if got := NormalizeGoalMode(raw); got != want {
			t.Fatalf("NormalizeGoalMode(%q) = %q, want %q", raw, got, want)
		}
	}

	// Explicit mode wins over wording; an unknown explicit mode fails closed.
	if open, ok := goalOpenEndedForMode("Find IDOR in acme.test", "", GoalModeOpenEnded); !ok || !open {
		t.Fatalf("explicit open_ended must override finite wording")
	}
	if open, ok := goalOpenEndedForMode("Find as many RCE vulnerabilities as possible", "", GoalModeFinite); !ok || open {
		t.Fatalf("explicit finite must override phrase-y wording")
	}
	if _, ok := goalOpenEndedForMode("Find IDOR in acme.test", "", "sometimes"); ok {
		t.Fatal("unrecognized explicit goal_mode must fail closed")
	}
}

// TestOpenEndedHuntGoalCannotBeProvenByOneFinding reproduces the php.testsparker
// premature-completion bug: the default hunt goal is open-ended, so a single
// confirmed finding must not mark it met while hunting work is still active.
func TestOpenEndedHuntGoalCannotBeProvenByOneFinding(t *testing.T) {
	d := testDB(t)
	t.Cleanup(func() { _ = d.Close() })
	task, err := d.CreateTask("open-ended hunt", "http://php.testsparker.com", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM tasks WHERE id=$1`, task.ID) })
	store := d.Exploration(task.ExplorationID)

	goalID, err := store.AddNode(db.KindGoal, map[string]any{
		"text": DefaultHuntGoal, "source": "default",
	}, 0, "open", "system", nil)
	if err != nil {
		t.Fatal(err)
	}
	findingNodeID, err := store.AddNode(db.KindFinding, map[string]any{
		"summary": "Reflected XSS", "severity": "medium", "vulnclass": "xss",
	}, 0, "confirmed", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	fid, err := store.AddStandaloneFinding(task.ID, findingNodeID, "xss", "Reflected XSS", "medium", "summary", "evidence", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`UPDATE findings SET verification_status='verified', report='# report' WHERE id=$1`, fid); err != nil {
		t.Fatal(err)
	}
	if _, err := d.SetFindingStatus(fid, db.FindingConfirmed); err != nil {
		t.Fatal(err)
	}

	ts := NewToolSet(store, "planner")
	ts.SetTaskID(task.ID)
	ts.as = d.Assets()
	prove := ts.proveGoal()

	call := func(payload map[string]any) (string, bool) {
		t.Helper()
		in, _ := json.Marshal(payload)
		res, err := prove.Call(context.Background(), in, nil)
		if err != nil {
			t.Fatal(err)
		}
		return res.Flatten(), res.IsError
	}

	// A confirmed finding must not prove the open-ended hunt goal.
	msg, isErr := call(map[string]any{
		"goal_id": goalID, "evidence_id": findingNodeID, "reason": "found a medium XSS",
	})
	if !isErr || !strings.Contains(msg, "open-ended") {
		t.Fatalf("open-ended hunt goal must refuse a single-finding proof, got isErr=%v: %s", isErr, msg)
	}
	if g, _ := store.GetNode(goalID); g == nil || g.State == "met" {
		t.Fatalf("goal was marked met by a single finding: %+v", g)
	}

	// Even an exhausted proof must wait for the active hunt to drain.
	intentID, err := store.AddNode(db.KindIntent, map[string]any{"summary": "keep hunting"}, 0, "open", "planner", nil)
	if err != nil {
		t.Fatal(err)
	}
	msg, isErr = call(map[string]any{
		"goal_id": goalID, "evidence_id": findingNodeID, "reason": "hunt exhausted", "exhausted": true,
	})
	if !isErr || !strings.Contains(msg, "intent") {
		t.Fatalf("exhausted open-ended goal must wait for active intents, got isErr=%v: %s", isErr, msg)
	}

	// Once the frontier is drained, the exhausted proof closes the goal.
	if err := store.SetNodeState(intentID, "done"); err != nil {
		t.Fatal(err)
	}
	msg, isErr = call(map[string]any{
		"goal_id": goalID, "evidence_id": findingNodeID, "reason": "all directions drained", "exhausted": true,
	})
	if isErr {
		t.Fatalf("exhausted proof after drain was refused: %s", msg)
	}
	if !ts.GoalMet {
		t.Fatal("exhausted open-ended goal was proven but GoalMet was not set")
	}
}

func TestPlannerPromptMarksOpenEndedHuntAsExhaustive(t *testing.T) {
	if !strings.Contains(plannerDefaultTmpl, "Open-ended hunt goals are never proven by one finding") {
		t.Fatal("planner prompt must forbid proving an open-ended hunt goal from one finding")
	}
}
