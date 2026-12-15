package agent

import (
	"context"
	"strings"

	"obsidra/db"
	"obsidra/intercept"
)

// constraintBlock renders this task's operation constraints (task_constraints) as a
// high-priority block appended to the planner/worker system prompt. allow/deny are
// grouped; empty string when there are no constraints (or ts is nil). The framing
// deliberately puts these ABOVE the exploration/expansion heuristics so a declared
// boundary wins the tug-of-war against "chase another entry surface".
func constraintBlock(ts *db.ExplorationStore) string {
	if ts == nil {
		return ""
	}
	var b strings.Builder
	rows, err := ts.ListConstraints()
	if err == nil {
		var allow, deny []string
		for _, c := range rows {
			text := strings.TrimSpace(c.Text)
			if text == "" {
				continue
			}
			if c.Kind == "allow" {
				allow = append(allow, "- "+text)
			} else {
				deny = append(deny, "- "+text)
			}
		}
		if len(allow) > 0 || len(deny) > 0 {
			b.WriteString("\n\n[Operation constraints (highest priority, overriding every exploration/expansion heuristic below; before creating each intent and before performing each action you must self-check for a violation, and must not proceed if one exists)]:")
			if len(allow) > 0 {
				b.WriteString("\nAllowed operations:\n")
				b.WriteString(strings.Join(allow, "\n"))
			}
			if len(deny) > 0 {
				b.WriteString("\nForbidden operations:\n")
				b.WriteString(strings.Join(deny, "\n"))
			}
			b.WriteString("\n(Finding a new target/port/host outside the constraints does not mean it is authorized: unless it falls inside the allowed scope above, record it as an out-of-scope fact and skip it, and neither derive intents from it nor act on it.)")
		}
	}
	if policy := intercept.TaskGuardPolicyPrompt(context.Background(), ts.DB(), ts.ID()); policy != "" {
		if b.Len() > 0 {
			b.WriteString("\n\n")
		}
		b.WriteString(policy)
	}
	return b.String()
}
