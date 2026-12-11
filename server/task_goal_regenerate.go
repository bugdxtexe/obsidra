package server

import (
	"context"
	"net/http"
	"strconv"
	"strings"
	"time"

	"obsidra/agent"
)

// regenerateTaskGoal re-derives an existing task's goal from its description and stores it on
// the task. Only the goal text is replaced: the goal nodes the planner already works from are
// state the task has built up, and they are edited one by one in the Goals list.
func (s *Server) regenerateTaskGoal(w http.ResponseWriter, r *http.Request) {
	t, ok := s.m.Task(r.PathValue("id"))
	if !ok {
		writeErr(w, 404, "task not found")
		return
	}
	description := strings.TrimSpace(t.Description)
	if description == "" {
		writeErr(w, 400, "this task has no description to derive goals from")
		return
	}
	mode, goals, rules := "default", []previewGoal{{Text: agent.DefaultHuntGoal}}, []string(nil)
	// A targets-only description has no objective to read: it keeps the default hunt goal,
	// exactly as creation resolves it.
	if agent.PlanGoal("", description).Mode != agent.GoalModeDefault {
		ctx, cancel := context.WithTimeout(r.Context(), 180*time.Second)
		defer cancel()
		derived := s.deriveGoals(ctx, description)
		mode, goals, rules = derived.Mode, derived.Goals, derived.Rules
	}
	text := composeGoalText(goals, rules)
	if strings.TrimSpace(text) == "" {
		writeErr(w, 500, "goal derivation produced nothing")
		return
	}
	id, err := strconv.ParseInt(t.ID, 10, 64)
	if err != nil || s.m.pg == nil {
		writeErr(w, 500, "task store unavailable")
		return
	}
	if err := s.m.pg.SetTaskGoal(id, text); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	t.setGoalText(text)
	// Wake the planner so the next round reads the new goal instead of the old one.
	t.NotifyHint([]string{"the operator regenerated the task goal; the goal below replaced the previous one"})
	writeJSON(w, 200, map[string]any{"mode": mode, "text": text, "goals": goals, "rules": rules})
}

// composeGoalText joins derived goals (one per line) with the program's acceptance rules, the
// same shape the create form writes into the Goal box.
func composeGoalText(goals []previewGoal, rules []string) string {
	var lines []string
	for _, g := range goals {
		if text := strings.TrimSpace(g.Text); text != "" {
			lines = append(lines, text)
		}
	}
	ruleLines := make([]string, 0, len(rules))
	for _, rule := range rules {
		if r := strings.TrimSpace(rule); r != "" {
			ruleLines = append(ruleLines, "- "+r)
		}
	}
	if len(ruleLines) > 0 {
		if len(lines) > 0 {
			lines = append(lines, "")
		}
		lines = append(lines, "Program rules (acceptance):")
		lines = append(lines, ruleLines...)
	}
	return strings.Join(lines, "\n")
}
