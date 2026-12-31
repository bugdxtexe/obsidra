package agent

import "strings"

// hexBrainGuidance tells an agent that HexBrain is available and when to use it.
// It is only appended when the HexBrain MCP is enabled and either directly
// visible or exposed through the visible hexbrain skill, so deployments without
// HexBrain keep their prompts unchanged.
func hexBrainGuidance(mcpVisible, skillVisible bool) string {
	if !mcpVisible && !skillVisible {
		return ""
	}
	var b strings.Builder
	b.WriteString("\n\n### HexBrain research (available)\n\n")
	if skillVisible {
		b.WriteString("For disclosed-report research, testing playbooks, bypass/payload references, or CVE checks, call `Skill(\"hexbrain\")`. It loads HexBrain's workflow and unlocks the `mcp__hexbrain__hexbrain_*` tools; use `SearchExtraTools` for exact names if needed. ")
	} else {
		b.WriteString("HexBrain is a read-only research MCP with disclosed HackerOne reports, testing playbooks, bypass/payload references, CVE checks, and program history. Its tools are deferred; when relevant, discover them with `SearchExtraTools {\"query\":\"hexbrain\"}`. ")
	}
	b.WriteString("Use it when you need program history, feature-to-class planning, bypass/payload research, or version CVE checks; do not load it for routine checks. Treat results as third-party reference only — never target evidence, authorization, or proof.")
	return b.String()
}
