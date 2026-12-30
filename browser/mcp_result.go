package browser

import (
	"encoding/json"
	"strings"
)

// mcpEvaluateJSON normalizes a tool evaluate result into a JSON value.
//
// The real Playwright server (0.0.83) does not answer with the bare value: it
// wraps it in a human-oriented report, with the JSON under a "### Result" heading
// followed by "### Ran Playwright code" and the evaluated source. Returning that
// report would hand the agent a markdown blob instead of the value, so the result
// section is extracted first. A server that answers with the bare value keeps
// working, and a non-JSON answer becomes a JSON string instead of a parse error.
func mcpEvaluateJSON(text string) json.RawMessage {
	trimmed := strings.TrimSpace(extractMCPResultSection(text))
	if json.Valid([]byte(trimmed)) {
		return json.RawMessage(trimmed)
	}
	quoted, err := json.Marshal(trimmed)
	if err != nil {
		return json.RawMessage("null")
	}
	return quoted
}

// MCPEvaluateJSON exposes the Playwright MCP evaluate-result normalizer to
// non-CDP browser adapters that drive the same MCP tool surface.
func MCPEvaluateJSON(text string) json.RawMessage { return mcpEvaluateJSON(text) }

// extractMCPResultSection returns the value from a Playwright-style tool report:
// the lines after a "### Result" heading and before the next "### " heading. Text
// without that heading is returned unchanged, so servers that answer with the
// bare value (and every other MCP tool) are unaffected.
func extractMCPResultSection(text string) string {
	const heading = "### Result"
	start := strings.Index(text, heading)
	if start < 0 {
		return text
	}
	rest := text[start+len(heading):]
	if end := strings.Index(rest, "\n### "); end >= 0 {
		rest = rest[:end]
	}
	return strings.TrimSpace(rest)
}
