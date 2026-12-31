package agent

import (
	"strings"
	"testing"
)

func TestHexBrainGuidanceOnlyWhenAvailable(t *testing.T) {
	if got := hexBrainGuidance(false, false); got != "" {
		t.Fatalf("unavailable MCP and skill must not produce guidance, got %q", got)
	}

	skillOnly := hexBrainGuidance(false, true)
	if !strings.Contains(skillOnly, `Skill("hexbrain")`) {
		t.Fatalf("skill-only guidance must tell the agent to load the skill: %s", skillOnly)
	}

	skill := hexBrainGuidance(true, true)
	for _, want := range []string{`Skill("hexbrain")`, "mcp__hexbrain__hexbrain_*", "never target evidence"} {
		if !strings.Contains(skill, want) {
			t.Fatalf("skill guidance missing %q: %s", want, skill)
		}
	}

	direct := hexBrainGuidance(true, false)
	for _, want := range []string{`SearchExtraTools {"query":"hexbrain"}`, "program history", "never target evidence"} {
		if !strings.Contains(direct, want) {
			t.Fatalf("direct guidance missing %q: %s", want, direct)
		}
	}
	if strings.Contains(direct, `Skill("hexbrain")`) {
		t.Fatalf("direct guidance should not tell an agent to load an invisible skill: %s", direct)
	}
}
